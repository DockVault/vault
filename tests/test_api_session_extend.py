"""Staying signed in (POST /auth/session/extend).

A new token for the same account; the session behind the old one ends at once, so the old token is refused
everywhere and the extend request cannot be replayed; the token carries how and when the person signed in; a
renewal is refused once a second factor is needed that the token does not show; a temporary credential's
session is not extended; the renewal limit setting is bounded; recorded.
"""
import os
import subprocess
import time

import pytest
import requests

from conftest import ApiClient, BASE_URL

pytestmark = pytest.mark.integration

DB = os.environ.get("VAULT_DB_CONTAINER", "vault-db")


def _psql(sql):
    out = subprocess.run(["docker", "exec", DB, "psql", "-U", "sftp_user", "-d", "sftp_db", "-tAc", sql],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[:300]
    return out.stdout.strip()


def _me(token):
    return requests.get(f"{BASE_URL}/users/me", headers={"Authorization": f"Bearer {token}"}, timeout=15)


def _extend(token):
    return requests.post(f"{BASE_URL}/auth/session/extend", headers={"Authorization": f"Bearer {token}"}, timeout=15)


def test_extend_gives_a_new_token_and_kills_the_old_one(admin):
    u = admin.create_user(role="user")
    try:
        c = ApiClient(); c.login(u["_username"], u["_password"])
        old = c.token
        assert _me(old).status_code == 200
        r = _extend(old)
        assert r.status_code == 200, r.text
        new = r.json()["access_token"]
        assert new and new != old and r.json()["expires_at"].endswith("Z")
        # The new token works; the old one is refused at once, so the same request replayed is refused too.
        assert _me(new).status_code == 200
        assert _me(old).status_code == 401
        assert _extend(old).status_code == 401
        # The new session can be extended again in its turn, and the one before it dies the same way.
        r2 = _extend(new)
        assert r2.status_code == 200, r2.text
        assert _me(new).status_code == 401 and _me(r2.json()["access_token"]).status_code == 200
        assert int(_psql(f"SELECT count(*) FROM audit_logs WHERE action='session_extended' AND username='{u['_username']}'")) >= 2
    finally:
        admin.delete_user(u["id"])


def test_each_sign_in_has_its_own_id_and_its_renewals_keep_it(admin):
    # Two sign-ins of one person: each has its own id, and a renewal keeps the id of the sign-in it renews.
    u = admin.create_user(role="user")
    try:
        one, two = ApiClient(), ApiClient()
        one.login(u["_username"], u["_password"])
        two.login(u["_username"], u["_password"])
        a, b = _claims(one.token), _claims(two.token)
        assert a.get("sign_in_id") and b.get("sign_in_id") and a["sign_in_id"] != b["sign_in_id"]
        renewed = _extend(one.token)
        assert renewed.status_code == 200, renewed.text
        assert _claims(renewed.json()["access_token"])["sign_in_id"] == a["sign_in_id"]
    finally:
        admin.delete_user(u["id"])


def test_a_temporary_credentials_session_is_not_extended(admin):
    v = admin.create_vault(name="extend-temp")
    try:
        scope = {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": ["vault.see_info", "vault.see_files"], "temp": {}}
        tc = admin.post("/auth/temp-credentials", json={"validity_minutes": 30, "scope": scope,
                                                        "vault_access_mode": "all", "selected_vaults": []})
        assert tc.status_code == 200, tc.text   # the test is not optional: a credential is minted here
        t = ApiClient(); t.login(tc.json()["temp_username"], tc.json()["credential"])
        assert _extend(t.token).status_code == 403
        assert _me(t.token).status_code == 200   # and its own session still works
    finally:
        admin.delete_vault(v["id"])


def _claims(token):
    import base64
    import json
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def test_a_renewal_carries_how_the_person_signed_in_and_when(admin):
    from _sf_helpers import enroll_totp, totp
    u = admin.create_user(role="user")
    try:
        c = ApiClient(); c.login(u["_username"], u["_password"])
        secret, _codes = enroll_totp(u, c)
        # A two-step sign-in: the token says password and TOTP, and when the factor was proved.
        pre = requests.post(f"{BASE_URL}/auth/login", json={"username": u["_username"], "password": u["_password"]},
                            timeout=15).json()["pre_auth_token"]
        r = requests.post(f"{BASE_URL}/auth/second-factor/verify", headers={"Authorization": f"Bearer {pre}"},
                          json={"method": "totp", "code": totp(secret, 1)}, timeout=15)
        assert r.status_code == 200, r.text
        first = r.json()["access_token"]
        before = _claims(first)
        assert before["amr"] == ["pwd", "totp"] and before["mfa_at"] and before["sign_in_id"]
        # A renewal in a later second than the sign-in, so a renewal that took its own time could not pass.
        time.sleep(1.1)
        renewed = _extend(first)
        assert renewed.status_code == 200, renewed.text
        after = _claims(renewed.json()["access_token"])
        assert after["amr"] == before["amr"] and after["mfa_at"] == before["mfa_at"]
        assert after["sign_in_id"] == before["sign_in_id"]
        # The sign-in, not the renewal: the first token's own auth_time when it carries one (a sign-in that
        # took more than one step can say it began a second before the token was made), else its iat.
        signed_in = before.get("auth_time", before["iat"])
        assert signed_in <= before["iat"]
        assert after["auth_time"] == signed_in and after["iat"] > signed_in
        again = _claims(_extend(renewed.json()["access_token"]).json()["access_token"])
        assert again["auth_time"] == signed_in and again["amr"] == before["amr"]
        assert again["sign_in_id"] == before["sign_in_id"]
        rows = _psql(f"SELECT details::text FROM audit_logs WHERE action='session_extended' AND username='{u['_username']}' "
                     "ORDER BY timestamp DESC LIMIT 1")
        assert '"ended_session"' in rows and '"new_session"' in rows and '"signed_in_at"' in rows
    finally:
        admin.delete_user(u["id"])


def test_a_renewal_is_refused_once_the_account_needs_a_second_factor_its_token_does_not_show(admin):
    from _sf_helpers import enroll_totp
    u = admin.create_user(role="user")
    try:
        c = ApiClient(); c.login(u["_username"], u["_password"])
        assert _extend(c.token).status_code == 200
        c.login(u["_username"], u["_password"])
        # Enrolled after signing in with the password alone: this sign-in is not renewed, and goes on until it ends.
        enroll_totp(u, c)
        r = _extend(c.token)
        assert r.status_code == 403 and "second factor" in r.text, r.text
        assert _me(c.token).status_code == 200
    finally:
        admin.delete_user(u["id"])


def test_the_renewal_limit_setting_is_bounded_by_the_timeout_and_thirty_days(admin, admin_creds):
    from _sf_helpers import put_settings_with_password
    pw = admin_creds["password"]
    before = admin.get("/settings").json()
    try:
        # A longer limit without the password is refused before its value is looked at; a shorter one is not.
        refused = admin.put("/settings", json={"session_renewal_max_hours": 48})
        assert refused.status_code == 403 and "step_up_required" in refused.text, refused.text
        assert admin.put("/settings", json={"session_renewal_max_hours": "x"}).status_code == 400
        assert admin.put("/settings", json={"session_renewal_max_hours": -1}).status_code == 400
        assert put_settings_with_password(admin, pw, {"session_renewal_max_hours": 721}).status_code == 400
        r = put_settings_with_password(admin, pw, {"session_timeout": 180, "session_renewal_max_hours": 2})
        assert r.status_code == 400 and "at least the session timeout" in r.text, r.text
        assert put_settings_with_password(admin, pw, {"session_timeout": 180,
                                                      "session_renewal_max_hours": 3}).status_code in (200, 204)
        assert admin.get("/settings").json()["session_renewal_max_hours"] == 3
        # Back to the default limit (24 hours): longer than 3, so the password again.
        assert put_settings_with_password(admin, pw, {"session_renewal_max_hours": 0}).status_code in (200, 204)
    finally:
        put_settings_with_password(admin, pw, {"session_timeout": before.get("session_timeout") or 0,
                                               "session_renewal_max_hours": before.get("session_renewal_max_hours") or 0})


def test_a_temporary_credentials_session_knows_when_its_credential_ends(admin):
    v = admin.create_vault(name="extend-temp-end")
    try:
        scope = {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": ["vault.see_info", "vault.see_files"], "temp": {}}
        tc = admin.post("/auth/temp-credentials", json={"validity_minutes": 30, "scope": scope,
                                                        "vault_access_mode": "all", "selected_vaults": []})
        assert tc.status_code == 200, tc.text
        t = ApiClient(); t.login(tc.json()["temp_username"], tc.json()["credential"])
        probe = requests.get(f"{BASE_URL}/auth/session", headers={"Authorization": f"Bearer {t.token}"}, timeout=15).json()
        assert probe["is_temp_session"] is True and probe["temp_ends_at"].endswith("Z")
        from datetime import datetime, timedelta
        ends = datetime.fromisoformat(probe["temp_ends_at"].replace("Z", ""))
        assert datetime.utcnow() < ends <= datetime.utcnow() + timedelta(minutes=31)
        assert "temp_ends_at" not in requests.get(f"{BASE_URL}/auth/session", headers={"Authorization": f"Bearer {admin.token}"},
                                                  timeout=15).json()
    finally:
        admin.delete_vault(v["id"])


@pytest.mark.parametrize("meanwhile,status", [("renewed", 200), ("renewed twice", 200), ("signed out", 401),
                                              ("renewed, then signed out", 401),
                                              ("renewed, then signed out with the token before", 401)])
def test_a_piece_of_an_upload_on_its_way_while_the_session_is_renewed_is_kept(admin, meanwhile, status):
    """A piece may take a minute to arrive, and who sent it is asked again when it has. The person who pressed "Stay
    signed in" meanwhile is still signed in; the one who signed out is not. Mutation: the second ask as strict as the
    door: the piece refused after a renewal, and the upload stopped, caught."""
    import http.client
    from urllib.parse import urlsplit
    size = 1024 * 1024
    person = admin.create_user(role="user")
    try:
        client = ApiClient()
        client.login(person["_username"], person["_password"])
        at = f"/vaults/{client.create_vault()['id']}/uploads"
        opened = client.post(at, json={"file_name": "slow.bin", "total_size": size, "total_chunks": 1,
                                       "chunk_size": size}).json()["session_id"]
        to = urlsplit(BASE_URL)
        kind = http.client.HTTPSConnection if to.scheme == "https" else http.client.HTTPConnection
        line = kind(to.hostname, to.port, timeout=30)
        line.putrequest("PUT", f"{at}/{opened}/chunks/0")
        for name, value in (("Authorization", f"Bearer {client.token}"), ("Content-Length", str(size)),
                            ("Content-Type", "application/octet-stream")):
            line.putheader(name, value)
        line.endheaders()
        line.send(b"a" * (size // 2))
        time.sleep(1)
        token = client.token
        for _ in range({"renewed": 1, "renewed twice": 2, "signed out": 0}.get(meanwhile, 1)):
            token = _extend(token).json()["access_token"]
        if meanwhile.endswith("the token before"):
            ended = requests.post(f"{BASE_URL}/auth/sign-out", headers={"Authorization": f"Bearer {client.token}"},
                                  json={}, timeout=15)
            assert ended.status_code == 200 and ended.json()["session_ended"] is True, ended.text
        elif "signed out" in meanwhile:
            assert requests.post(f"{BASE_URL}/api/logout", headers={"Authorization": f"Bearer {token}"},
                                 timeout=15).status_code == 200
        line.send(b"a" * (size - size // 2))
        answer = line.getresponse()
        said = answer.read()
        line.close()
        assert answer.status == status, said
        if status == 200:
            done = requests.post(f"{BASE_URL}{at}/{opened}/complete", headers={"Authorization": f"Bearer {token}"},
                                 timeout=60)
            assert done.status_code == 200, done.text
    finally:
        admin.delete_user(person["id"])
