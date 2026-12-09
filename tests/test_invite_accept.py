"""Live API acceptance for the PUBLIC invitation-acceptance flow.

Unauthenticated GET /invites/{token} + POST /invites/{token}/accept. The security-critical properties
are asserted here: a single generic response for every non-usable token (no enumeration oracle), a
mass-assignment-proof accept (identity comes from the invite row, never the body), single-use under
REAL concurrency (two simultaneous accepts -> exactly one account), per-IP + per-prefix rate limiting,
and audit on every outcome. Legacy/edge states are seeded with ``docker exec psql``.
"""
import concurrent.futures
import os
import subprocess

import pytest

import conftest
from conftest import ApiClient, host_command, unique

pytestmark = pytest.mark.integration

DB = os.environ.get("VAULT_DB_CONTAINER", "vault-db")
STRONG_PW = "AcceptPassw0rd!123"

ACCOUNT_KEYS = ("email_requirement", "invite_enabled", "invite_ttl_hours", "signup_enabled",
                "signup_email_domain_mode", "signup_email_domains", "login_identifier")
PW_KEYS = ("password_min_length", "require_uppercase", "require_lowercase",
           "require_numbers", "require_special")


def _psql(sql, fetch=True):
    cmd = ["docker", "exec", DB, "psql", "-U", "sftp_user", "-d", "sftp_db"]
    cmd += ["-tAc", sql] if fetch else ["-c", sql]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, f"psql failed: {out.stderr[:400]}"
    return out.stdout.strip()


def _q(v):
    return "'" + str(v).replace("'", "''") + "'"


def restorable(snap):
    """``snap`` as a PUT /settings can put it back: a password toggle the settings never held reads as None, which
    PUT refuses (a toggle is true or false), so it goes back as off, which is what an absent toggle means. A
    minimum length never held goes back as None, which PUT stores and the policy reads as the floor."""
    return {k: (False if k.startswith("require_") and v is None else v) for k, v in snap.items()}


def _from_the_host():
    """Whether people arrive by an invitation made from the host alone (DEPLOYMENT_PROFILE=personal): there the
    invitation switch is pinned off, and the invitations the tests accept are made from the host."""
    return conftest.deployment_kind() == conftest.PERSONAL


@pytest.fixture
def invites_on(admin):
    before = admin.get("/settings").json()
    snap = restorable({k: before.get(k) for k in (ACCOUNT_KEYS + PW_KEYS)})
    switch = {} if _from_the_host() else {"invite_enabled": True}
    r = admin.put("/settings", json={
        **switch, "invite_ttl_hours": 48,
        "email_requirement": "optional", "signup_email_domain_mode": "off", "signup_email_domains": []})
    assert r.status_code == 200, r.text
    yield
    r = admin.put("/settings", json=snap)
    assert r.status_code == 200, r.text


def _mint(admin, **body):
    if _from_the_host():
        return _made_from_the_host(**body)
    r = admin.post("/invites", json=body)
    assert r.status_code == 200, r.text
    return r.json()          # includes token + token_prefix


def _made_from_the_host(username, role="user", email=None):
    """An invitation made from the host (python -m app.core.host_operator invite), with what the tests read of one
    POST /invites made: its token and username, and its id and token_prefix from its row. Always with an address."""
    assert role == "user", "the host invites people for the role user alone"
    code, inv = host_command("invite", "--username", username, "--email", email or f"{username}@example.com",
                             "--ttl-hours", "48")
    assert code == 0 and inv.get("token"), inv
    row = _psql(f"SELECT id::text || '|' || token_prefix FROM account_invitations WHERE username={_q(username)} "
                "ORDER BY expires_at DESC LIMIT 1")
    inv["id"], inv["token_prefix"] = row.split("|")
    return inv


def _anon():
    return ApiClient()       # no login


def _cleanup_user(admin, username):
    for u in admin.get("/users").json():
        if u.get("username") == username:
            admin.delete_user(u["id"])
            return


# --- GET: happy path + no leakage -------------------------------------------
def test_get_returns_form_fields_only(admin, invites_on):
    inv = _mint(admin, username=unique("g"), role="user")
    r = _anon().get(f"/invites/{inv['token']}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["username"] == inv["username"]
    assert "password_policy" in body and "min_length" in body["password_policy"]
    # never leak internals
    for leaked in ("id", "token", "token_hash", "token_prefix", "role", "created_by"):
        assert leaked not in body, f"GET leaked {leaked}"


# --- anti-enumeration: every non-usable token looks identical ----------------
def test_generic_response_for_every_bad_state(admin, invites_on):
    unknown = _anon().get(f"/invites/{'z' * 43}")
    good = _mint(admin, username=unique("exp"), role="user")
    _psql(f"UPDATE account_invitations SET expires_at = now() - interval '1 hour' WHERE id={_q(good['id'])}", fetch=False)
    expired = _anon().get(f"/invites/{good['token']}")
    rev = _mint(admin, username=unique("rev"), role="user")
    admin.delete(f"/invites/{rev['id']}")
    revoked = _anon().get(f"/invites/{rev['token']}")
    acc = _mint(admin, username=unique("acc"), role="user")
    _psql(f"UPDATE account_invitations SET accepted_at = now() WHERE id={_q(acc['id'])}", fetch=False)
    accepted = _anon().get(f"/invites/{acc['token']}")
    for r in (unknown, expired, revoked, accepted):
        assert r.status_code == 404 and r.json()["detail"] == "Invitation not found."


def test_tampered_token_is_generic_404(admin, invites_on):
    inv = _mint(admin, username=unique("tamper"), role="user")
    tok = inv["token"]
    flipped = tok[:-1] + ("a" if tok[-1] != "a" else "b")   # same prefix, wrong hash
    r = _anon().get(f"/invites/{flipped}")
    assert r.status_code == 404 and r.json()["detail"] == "Invitation not found."


# --- accept: happy path ------------------------------------------------------
def test_accept_creates_the_account_with_the_invited_role(admin, invites_on):
    uname = unique("acc")
    inv = _mint(admin, username=uname, role="user")
    try:
        r = _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW})
        assert r.status_code == 200, r.text
        # the account exists with the invited role and the invite is consumed + linked
        role = _psql(f"SELECT role FROM users WHERE username={_q(uname)}")
        assert role.lower().endswith("user") and "admin" not in role.lower()
        linked = _psql(f"SELECT (accepted_at IS NOT NULL) AND (accepted_user_id IS NOT NULL) "
                       f"FROM account_invitations WHERE id={_q(inv['id'])}")
        assert linked == "t"
    finally:
        _cleanup_user(admin, uname)


# --- mass-assignment: privileged fields in the body are ignored --------------
NAME_IS_SET = "This invitation's username is set: it cannot be chosen."


def test_accept_ignores_privileged_body_fields(admin, invites_on):
    uname = unique("mass")
    inv = _mint(admin, username=uname, role="user")
    try:
        # The invitation's own username sent back (as a form that sends what it showed) is no choice.
        r = _anon().post(f"/invites/{inv['token']}/accept", json={
            "password": STRONG_PW, "role": "admin", "username": uname,
            "is_locked": False, "is_active": True, "storage_quota_gb": 99999})
        assert r.status_code == 200, r.text
        # username + role come from the invite ROW, not the body
        row = _psql(f"SELECT username||'|'||role FROM users WHERE username={_q(uname)}")
        assert row and "admin" not in row.lower()
    finally:
        _cleanup_user(admin, uname)


def test_accept_refuses_another_username_for_an_invitation_whose_name_is_set(admin, invites_on):
    # Only an invitation whose username the host drew takes one chosen at acceptance; any other refuses a
    # different name outright, before an account is made, and stays open for its invitee.
    uname, other = unique("named"), unique("attacker")
    inv = _mint(admin, username=uname, role="user")
    try:
        r = _anon().post(f"/invites/{inv['token']}/accept", json={
            "password": STRONG_PW, "role": "admin", "username": other,
            "is_locked": False, "is_active": True, "storage_quota_gb": 99999})
        assert r.status_code == 400 and r.json()["detail"] == NAME_IS_SET, r.text
        made = _psql(f"SELECT count(*) FROM users WHERE username IN ({_q(uname)}, {_q(other)})")
        assert made == "0", made
        assert _anon().get(f"/invites/{inv['token']}").status_code == 200, "the refusal used up the invitation"
    finally:
        _cleanup_user(admin, uname)
        _cleanup_user(admin, other)
        admin.delete(f"/invites/{inv['id']}")


# --- accept-path body email is ASCII + domain gated (same as signup / mint) -------------------
def test_accept_body_email_is_ascii_and_domain_gated(admin, invites_on):
    # An email-less invite lets the invitee supply an address at accept time; it must pass the SAME
    # ASCII + domain allow/deny gates as self-signup and admin-mint (an independent re-impl on this
    # path). A rejection happens before the single-use claim, so the invite survives for the good one.
    admin.put("/settings", json={"signup_email_domain_mode": "denylist",
                                  "signup_email_domains": ["evil.com"]})
    inv = _mint(admin, username=unique("ag"), role="user")   # no email -> invitee supplies it
    try:
        for bad in ("x@evil.com", "x@sub.evil.com"):        # denylisted domain + subdomain
            r = _anon().post(f"/invites/{inv['token']}/accept",
                             json={"password": STRONG_PW, "email": bad})
            assert r.status_code == 400, (bad, r.text)
        # unicode IDN: EmailStr accepts it, so the 400 must come from the ASCII gate on this path
        r = _anon().post(f"/invites/{inv['token']}/accept",
                         json={"password": STRONG_PW, "email": "x@bücher.de"})
        assert r.status_code == 400, r.text
        # a permitted address still completes (the gate isn't just rejecting everything)
        ok = _anon().post(f"/invites/{inv['token']}/accept",
                          json={"password": STRONG_PW, "email": f"{unique('ok')}@good.example"})
        assert ok.status_code == 200, ok.text
    finally:
        _cleanup_user(admin, inv["username"])


# --- single-use: replay + REAL concurrency ----------------------------------
def test_accept_is_single_use_on_replay(admin, invites_on):
    uname = unique("replay")
    inv = _mint(admin, username=uname, role="user")
    try:
        assert _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW}).status_code == 200
        again = _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW})
        assert again.status_code == 404 and again.json()["detail"] == "Invitation not found."
    finally:
        _cleanup_user(admin, uname)


def test_concurrent_double_accept_creates_exactly_one_account(admin, invites_on):
    uname = unique("race")
    inv = _mint(admin, username=uname, role="user")
    token = inv["token"]
    try:
        def _do(_):
            return ApiClient().post(f"/invites/{token}/accept", json={"password": STRONG_PW}).status_code
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            statuses = sorted(ex.map(_do, range(2)))
        assert statuses.count(200) == 1, statuses            # exactly one winner
        assert all(s in (200, 404, 409) for s in statuses), statuses
        assert _psql(f"SELECT count(*) FROM users WHERE username={_q(uname)}") == "1"
    finally:
        _cleanup_user(admin, uname)


# --- disabled after mint -----------------------------------------------------
def test_disabled_after_mint_is_not_acceptable(admin, invites_on):
    inv = _mint(admin, username=unique("dis"), role="user")
    admin.put("/settings", json={"invite_enabled": False})
    try:
        assert _anon().get(f"/invites/{inv['token']}").status_code == 404
        assert _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW}).status_code == 404
    finally:
        admin.put("/settings", json={"invite_enabled": True})


# --- password policy ---------------------------------------------------------
def test_weak_password_rejected_against_policy(admin, invites_on):
    admin.put("/settings", json={"password_min_length": 14, "require_uppercase": True,
                                 "require_numbers": True, "require_special": True})
    inv = _mint(admin, username=unique("pw"), role="user")
    # meets the 8-char model floor but not the stricter org policy -> 400 (not 422)
    r = _anon().post(f"/invites/{inv['token']}/accept", json={"password": "lowercaseonly"})
    assert r.status_code == 400 and "password must" in r.json()["detail"].lower()
    # GET advertises the stricter policy so the form can mirror it
    view = _anon().get(f"/invites/{inv['token']}").json()["password_policy"]
    assert view["min_length"] == 14 and view["require_special"] is True


def test_too_short_password_is_422_model_floor(admin, invites_on):
    inv = _mint(admin, username=unique("short"), role="user")
    assert _anon().post(f"/invites/{inv['token']}/accept", json={"password": "Ab1!"}).status_code == 422


# --- email per policy --------------------------------------------------------
def test_email_required_when_invite_has_none_and_policy_requires(admin, invites_on):
    inv = _mint(admin, username=unique("noemail"), role="user")   # minted while optional
    admin.put("/settings", json={"email_requirement": "required"})
    try:
        r = _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW})
        assert r.status_code == 400 and "email" in r.json()["detail"].lower()
    finally:
        admin.put("/settings", json={"email_requirement": "optional"})


def test_email_in_use_rejected_at_accept(admin, invites_on):
    existing = admin.create_user(email=f"{unique('taken')}@example.com")
    inv = _mint(admin, username=unique("dupmail"), role="user")   # no email on the invite
    try:
        r = _anon().post(f"/invites/{inv['token']}/accept",
                         json={"password": STRONG_PW, "email": existing["email"]})
        assert r.status_code == 400 and "use" in r.json()["detail"].lower()
    finally:
        admin.delete_user(existing["id"])


# --- rate limiting -----------------------------------------------------------
def test_accept_rate_limited_per_token_prefix(admin, invites_on):
    inv = _mint(admin, username=unique("rl"), role="user")
    client = ApiClient()   # one fixed IP; the per-prefix limit (5/60s) trips regardless of IP
    saw_429 = False
    try:
        for _ in range(8):
            r = client.post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW})
            if r.status_code == 429:
                saw_429 = True
                break
        assert saw_429, "per-prefix accept rate limit never fired"
    finally:
        _cleanup_user(admin, inv["username"])   # the first attempt may have created the account


# --- authz: no auth required, not admin-gated --------------------------------
def test_public_endpoints_need_no_auth(admin, invites_on):
    inv = _mint(admin, username=unique("noauth"), role="user")
    # a bare anonymous client (no Authorization header) reaches both
    assert _anon().get(f"/invites/{inv['token']}").status_code == 200
    try:
        assert _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW}).status_code == 200
    finally:
        _cleanup_user(admin, inv["username"])


# --- audit -------------------------------------------------------------------
def test_accept_success_and_failure_are_audited(admin, invites_on):
    ok = _mint(admin, username=unique("aud"), role="user")
    try:
        assert _anon().post(f"/invites/{ok['token']}/accept", json={"password": STRONG_PW}).status_code == 200
        # a failed attempt on an unknown token
        _anon().post(f"/invites/{'y' * 43}/accept", json={"password": STRONG_PW})
        acc = _psql("SELECT count(*) FROM audit_logs WHERE action='account_invitation_accepted' "
                    f"AND details::text LIKE {_q('%' + ok['token_prefix'] + '%')}")
        fail = _psql("SELECT count(*) FROM audit_logs WHERE action='account_invitation_accept_failed'")
        assert int(acc) >= 1 and int(fail) >= 1
        # the plaintext token never appears in any audit row
        leak = _psql(f"SELECT count(*) FROM audit_logs WHERE details::text LIKE {_q('%' + ok['token'] + '%')}")
        assert int(leak) == 0
    finally:
        _cleanup_user(admin, ok["username"])


def test_post_resolution_validation_failure_is_audited(admin, invites_on):
    # A rejection AFTER the token resolves (here: a weak password) must still leave an audit trail,
    # tagged with the reason, and must NOT consume the single-use invite.
    admin.put("/settings", json={"password_min_length": 14, "require_special": True})
    inv = _mint(admin, username=unique("audfail"), role="user")
    try:
        before = int(_psql("SELECT count(*) FROM audit_logs WHERE action='account_invitation_accept_failed' "
                           f"AND details::text LIKE {_q('%weak_password%')}"))
        # >=8 chars (passes the model floor) but <14 and no special (fails the org policy) -> 400
        r = _anon().post(f"/invites/{inv['token']}/accept", json={"password": "abcdefghij"})
        assert r.status_code == 400, r.text
        after = int(_psql("SELECT count(*) FROM audit_logs WHERE action='account_invitation_accept_failed' "
                          f"AND details::text LIKE {_q('%weak_password%')}"))
        assert after == before + 1, "weak-password accept was not audited"
        # the single-use invite is NOT consumed by a validation failure — still claimable
        assert _anon().get(f"/invites/{inv['token']}").status_code == 200
    finally:
        admin.put("/settings", json={"password_min_length": None, "require_special": False})
        _cleanup_user(admin, inv["username"])


def test_accepting_an_administrators_invitation_records_who_invited(admin, invites_on):
    # Whoever invited held the link and could have accepted it themselves, so the new administrator is
    # recorded as made by them: it may not approve their held changes (app/core/admin_grants.py).
    uname = unique("invadm")
    me = admin.get("/users/me").json()
    inv = _mint(admin, username=uname, role="admin")
    try:
        r = _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW})
        assert r.status_code == 200, r.text
        row = _psql("SELECT g.granted_by_name || '|' || (g.granted_by_id::text) FROM admin_grants g "
                    f"JOIN users u ON u.id = g.user_id WHERE u.username={_q(uname)}")
        assert row == f"{me['username']}|{me['id']}"
    finally:
        _cleanup_user(admin, uname)


# How an administrator stops being one who can act, by the session's administrator, and the undoing.
FATES = {
    "demoted": lambda admin, uid: admin.patch(f"/users/{uid}", json={"role": "user"}),
    "deactivated": lambda admin, uid: admin.post(f"/api/user-management/users/{uid}/toggle-active"),
    "locked": lambda admin, uid: admin.post(f"/api/user-management/users/{uid}/toggle-locked"),
    "deleted": lambda admin, uid: admin.delete_user(uid),
}


@pytest.mark.parametrize("fate", sorted(FATES))
def test_an_administrators_invitation_goes_with_its_inviter(admin, invites_on, fate):
    # An administrator the session's administrator made invites a new administrator, and is then demoted,
    # deactivated, locked or deleted before the invitation is accepted. The invitation is revoked with
    # them, recorded, and cannot be accepted: its account would have been an administrator on the word of
    # someone who no longer is one. It kept the inviter's lineage when it was made all the same.
    me = admin.get("/users/me").json()
    inviter = admin.create_user(role="admin")
    inviter_client = ApiClient()
    inviter_client.login(inviter["_username"], inviter["_password"])
    uname = unique("invlin")
    inv = _mint(inviter_client, username=uname, role="admin")
    try:
        kept = _psql(f"SELECT inviter_lineage::text FROM account_invitations "
                     f"WHERE token_prefix={_q(inv['token_prefix'])}")
        assert inviter["id"] in kept and me["id"] in kept, kept
        assert FATES[fate](admin, inviter["id"]).status_code == 200
        listed = [i for i in admin.get("/invites").json() if i["id"] == inv["id"]]
        assert [i["status"] for i in listed] == ["revoked"], listed
        row = _psql("SELECT user_id::text || '|' || (details->>'revoked_because') || '|' || "
                    "(details->>'invited_by') FROM audit_logs WHERE action = 'account_invitation_revoked' "
                    f"AND resource_id = {_q(inv['id'])}")
        assert row == f"{me['id']}|{fate}|{inviter['_username']}", row
        assert _anon().get(f"/invites/{inv['token']}").status_code == 404
        r = _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW})
        assert r.status_code == 404, r.text
        assert _psql(f"SELECT count(*) FROM users WHERE username={_q(uname)}") == "0"
    finally:
        _cleanup_user(admin, uname)
        if fate != "deleted":
            admin.delete_user(inviter["id"])


def test_an_administrators_invitation_left_pending_by_a_departed_inviter_is_refused(admin, invites_on):
    # One left pending although its inviter was demoted (by a release that did not revoke it, or by a
    # change made outside the routes): acceptance refuses it, and records why.
    inviter = admin.create_user(role="admin")
    inviter_client = ApiClient()
    inviter_client.login(inviter["_username"], inviter["_password"])
    uname = unique("invleft")
    inv = _mint(inviter_client, username=uname, role="admin")
    try:
        _psql(f"UPDATE users SET role = 'USER' WHERE id = {_q(inviter['id'])}", fetch=False)
        assert _anon().get(f"/invites/{inv['token']}").status_code == 404
        r = _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW})
        assert r.status_code == 404, r.text
        assert _psql("SELECT count(*) FROM audit_logs WHERE action = 'account_invitation_accept_failed' "
                     f"AND details->>'token_prefix' = {_q(inv['token_prefix'])} "
                     "AND details->>'reason' = 'inviter_not_admin'") == "1"
        assert _psql(f"SELECT count(*) FROM users WHERE username={_q(uname)}") == "0"
    finally:
        admin.delete(f"/invites/{inv['id']}")
        admin.delete_user(inviter["id"])


def test_a_user_invitation_keeps_no_lineage(admin, invites_on):
    inv = _mint(admin, username=unique("invplain"), role="user")
    try:
        assert _psql(f"SELECT inviter_lineage IS NULL FROM account_invitations "
                     f"WHERE token_prefix={_q(inv['token_prefix'])}") == "t"
    finally:
        admin.delete(f"/invites/{inv['id']}")


@pytest.mark.parametrize("kept", ["system", "Server Configuration", "Erased-1234abcd"])
def test_an_invitation_an_older_release_made_for_a_kept_name_cannot_be_accepted(admin, invites_on, kept):
    """An older release let an invitation take a name that is now kept from accounts (one the server writes into
    the records for itself, or an erase's placeholder form): its lookup says not found, its acceptance is refused
    and audited, and no account is made under the name."""
    inv = _mint(admin, username=unique("kept"), role="user")
    try:
        _psql(f"UPDATE account_invitations SET username={_q(kept)} WHERE token_prefix={_q(inv['token_prefix'])}",
              fetch=False)
        before = int(_psql("SELECT count(*) FROM audit_logs WHERE action='account_invitation_accept_failed' "
                           f"AND details::text LIKE {_q('%username_reserved%')}"))
        assert _anon().get(f"/invites/{inv['token']}").status_code == 404
        r = _anon().post(f"/invites/{inv['token']}/accept", json={"password": STRONG_PW})
        assert r.status_code == 409, r.text
        assert _psql(f"SELECT count(*) FROM users WHERE username={_q(kept)}") == "0"
        after = int(_psql("SELECT count(*) FROM audit_logs WHERE action='account_invitation_accept_failed' "
                          f"AND details::text LIKE {_q('%username_reserved%')}"))
        assert after == before + 1
        assert _psql(f"SELECT accepted_at IS NULL FROM account_invitations "
                     f"WHERE token_prefix={_q(inv['token_prefix'])}") == "t"
    finally:
        admin.delete(f"/invites/{inv['id']}")
